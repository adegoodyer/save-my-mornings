package investigate

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

// Changes gives every CVE record that's new or changed since a time, from the CVE list's
// daily change sets. It calls use once for each, with its latest form. It fails if a day is
// missing, so that nobody takes the rest for everything.
func (w *Web) Changes(ctx context.Context, since, now time.Time, use func(cve.Record)) error {
	since, now = since.UTC(), now.UTC()
	latest := map[string]cve.Record{}
	today := now.Truncate(24 * time.Hour)
	for d := since.Truncate(24 * time.Hour); !d.After(today); d = d.AddDate(0, 0, 1) {
		raw, err := w.changeSet(ctx, d, now)
		for _, wait := range w.Waits {
			if err == nil || errors.Is(err, errNotFound) {
				break
			}
			select { // a short break in the network shouldn't cost a whole check
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			raw, err = w.changeSet(ctx, d, now)
		}
		if errors.Is(err, errNotFound) && now.Sub(d) < 3*time.Hour {
			continue // just after midnight there's none yet
		}
		if err != nil {
			return fmt.Errorf("the CVE list's changes for %s: %w", d.Format(time.DateOnly), err)
		}
		if err := unpack(raw, latest); err != nil {
			return fmt.Errorf("the CVE list's changes for %s: %w", d.Format(time.DateOnly), err)
		}
	}
	for _, r := range latest {
		if t, err := time.Parse(time.RFC3339, r.CVEMetadata.DateUpdated); err != nil || !t.Before(since) {
			use(r)
		}
	}
	return nil
}

// changeSet gets a day's changes. The one for a day that's over holds all of it. During the
// day there's one each hour, with everything since midnight.
func (w *Web) changeSet(ctx context.Context, d, now time.Time) ([]byte, error) {
	const base = "https://github.com/CVEProject/cvelistV5/releases/download/cve_%s_%s/%[1]s_delta_CVEs_at_%[3]s.zip"
	date := d.Format(time.DateOnly)
	last := 23
	if now.Sub(d) < 24*time.Hour {
		last = now.Hour()
	} else {
		raw, err := w.Get(ctx, fmt.Sprintf(base, date, "at_end_of_day", "end_of_day"))
		if len(raw) > 0 {
			return raw, nil // it doesn't change any more, so an old copy is as good
		}
		if !errors.Is(err, errNotFound) {
			return raw, err
		}
	}
	for h := last; h >= 0; h-- {
		hour := fmt.Sprintf("%02d00Z", h)
		raw, err := w.Get(ctx, fmt.Sprintf(base, date, hour, hour))
		if !errors.Is(err, errNotFound) {
			return raw, err
		}
	}
	return nil, errNotFound
}

func unpack(raw []byte, into map[string]cve.Record) error {
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	for _, f := range z.File {
		if !strings.HasPrefix(path.Base(f.Name), "CVE-") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxPage))
		_ = rc.Close()
		if err != nil {
			return err
		}
		r, err := cve.Parse(b)
		id := r.CVEMetadata.CVEID
		if err != nil {
			delete(into, id) // withdrawn since
			continue
		}
		into[id] = r
	}
	return nil
}
