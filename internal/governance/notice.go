package governance

import (
	"context"
	"database/sql"
	"strings"
	"unicode/utf8"

	"github.com/hendrikstill/still-certs/internal/identity"
)

// Limits of a Team notice.
const (
	MaxNoticeSubject = 200
	MaxNoticeText    = 4000
)

// Notice is a message from IT-Security to the Teams of selected Grants.
type Notice struct {
	IDs     []string `json:"ids"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
}

// NotifyTeams records one grant.notice_sent event per active Grant, all sharing a notice ID so
// the notifier can send each address one message covering its Grants. Other Grants are reported
// as failed.
func (s *Service) NotifyTeams(ctx context.Context, p identity.Principal, n Notice) ([]BulkResult, error) {
	if !p.Approver {
		return nil, errf(KindForbidden, "only IT-Security may notify Teams")
	}
	subject, text := strings.TrimSpace(n.Subject), strings.TrimSpace(n.Text)
	switch {
	case subject == "" || text == "":
		return nil, errf(KindInvalid, "a notice needs a subject and a text")
	case utf8.RuneCountInString(subject) > MaxNoticeSubject || strings.ContainsAny(subject, "\r\n"):
		return nil, errf(KindInvalid, "the subject must be one line of at most %d characters", MaxNoticeSubject)
	case utf8.RuneCountInString(text) > MaxNoticeText:
		return nil, errf(KindInvalid, "the text must be at most %d characters", MaxNoticeText)
	case len(n.IDs) == 0 || len(n.IDs) > MaxBulk:
		return nil, errf(KindInvalid, "select between 1 and %d Grants", MaxBulk)
	}
	noticeID := newID("ntc_")
	var out []BulkResult
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		out = make([]BulkResult, 0, len(n.IDs)) // InTx may retry the closure

		for _, id := range n.IDs {
			r := BulkResult{ID: id, OK: true}
			g, err := s.loadGrant(ctx, tx, id)
			switch {
			case KindOf(err) == KindNotFound:
				r.OK, r.Error = false, err.Error()
			case err != nil:
				return err
			case !g.active():
				r.OK, r.Error = false, "only active Grants can be noticed, this one is "+g.Status
			default:
				if err := s.audit.Append(ctx, tx, userActor(p), "grant.notice_sent", "grant:"+id,
					map[string]any{"noticeId": noticeID, "subject": subject, "text": text}); err != nil {
					return err
				}
			}
			out = append(out, r)
		}
		return nil
	})
	return out, err
}
