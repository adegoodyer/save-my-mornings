package alert

import "time"

// Problem is something wrong with smm itself, such as a collector that has gone quiet. It's sent
// once when it starts and once when it's fixed, each with what to do.
type Problem struct {
	Key     string    `json:"key"`   // the same for as long as it lasts
	Title   string    `json:"title"` // such as "web-server hasn't reported since 23 December"
	What    string    `json:"what,omitempty"`
	Do      string    `json:"do"`
	Since   time.Time `json:"since,omitzero"`
	Morning bool      `json:"morning,omitempty"` // it can wait for the morning message
}
