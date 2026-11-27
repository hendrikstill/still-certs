// Package clock abstracts the current time so expiry and renewal behaviour can be tested.
package clock

import "time"

type Clock interface {
	Now() time.Time
}

type System struct{}

func (System) Now() time.Time { return time.Now() }
