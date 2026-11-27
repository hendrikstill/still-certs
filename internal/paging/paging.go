// Package paging splits long lists into pages, newest first, using opaque cursors.
package paging

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

const (
	DefaultLimit = 100
	MaxLimit     = 500
)

var ErrInvalid = errors.New("invalid paging parameters")

// Page is one page of a list; Next is the cursor of the following page, empty on the last page.
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

// Key is the position of an item in a list ordered by K, then ID, both descending.
type Key struct {
	K  int64  `json:"k"`
	ID string `json:"i,omitempty"`
}

type Request struct {
	Limit int
	after *Key
}

// Parse reads the limit and cursor query parameters.
func Parse(limit, cursor string) (Request, error) {
	r := Request{Limit: DefaultLimit}
	if limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil || n < 1 || n > MaxLimit {
			return r, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalid, MaxLimit)
		}
		r.Limit = n
	}
	if cursor != "" {
		b, err := base64.RawURLEncoding.DecodeString(cursor)
		var k Key
		if err != nil || json.Unmarshal(b, &k) != nil {
			return r, fmt.Errorf("%w: unknown cursor", ErrInvalid)
		}
		r.after = &k
	}
	return r, nil
}

// SQL returns a condition placing rows after the cursor (always true on the first page) with its
// arguments, and the ORDER BY and LIMIT clause. idCol may be empty when keyCol is unique.
func (r Request) SQL(keyCol, idCol string) (cond string, args []any, tail string) {
	cond, tail = "1 = 1", fmt.Sprintf(" ORDER BY %s DESC LIMIT %d", keyCol, r.Limit+1)
	if idCol != "" {
		tail = fmt.Sprintf(" ORDER BY %s DESC, %s DESC LIMIT %d", keyCol, idCol, r.Limit+1)
	}
	switch {
	case r.after == nil:
	case idCol == "":
		cond, args = keyCol+" < ?", []any{r.after.K}
	default:
		cond, args = fmt.Sprintf("(%s < ? OR (%s = ? AND %s < ?))", keyCol, keyCol, idCol), []any{r.after.K, r.after.K, r.after.ID}
	}
	return cond, args, tail
}

// Finish turns up to Limit+1 rows fetched with SQL into a page.
func Finish[T any](r Request, rows []T, key func(T) Key) Page[T] {
	p := Page[T]{Items: rows}
	if p.Items == nil {
		p.Items = []T{}
	}
	if len(rows) > r.Limit {
		p.Items = rows[:r.Limit]
		b, _ := json.Marshal(key(p.Items[r.Limit-1]))
		p.Next = base64.RawURLEncoding.EncodeToString(b)
	}
	return p
}

// All wraps a short, complete list such as reference data in a single page.
func All[T any](items []T) Page[T] {
	if items == nil {
		items = []T{}
	}
	return Page[T]{Items: items}
}
