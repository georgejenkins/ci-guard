package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/redact"
)

// docker reads container names and start times from the Docker daemon. It never
// reads container environments or labels, which can hold secrets.
type docker struct {
	client  *http.Client
	monitor *monitor.Monitor
}

func newDocker(socket string, m *monitor.Monitor) *docker {
	return &docker{
		monitor: m,
		client: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", socket)
			},
		}},
	}
}

func (d *docker) get(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	u := "http://docker" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	res, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("Docker returned %s", res.Status)
	}
	return res, nil
}

type dockerEvent struct {
	Action string
	Actor  struct {
		ID         string
		Attributes struct {
			Image string `json:"image"`
			Name  string `json:"name"`
		}
	}
	TimeNano int64 `json:"timeNano"`
}

// watch records containers until ctx ends or the connection to Docker breaks.
func (d *docker) watch(ctx context.Context, ready chan<- struct{}) error {
	// Subscribe before listing, so that no container falls in between.
	res, err := d.get(ctx, "/events", url.Values{"filters": {`{"type":["container"],"event":["create","start"]}`}})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if err := d.list(ctx); err != nil {
		return err
	}
	close(ready)

	dec := json.NewDecoder(res.Body)
	for {
		var ev dockerEvent
		if err := dec.Decode(&ev); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("lost the connection to Docker")
		}
		c := monitor.Container{
			ID:    ev.Actor.ID,
			Name:  redact.Text(ev.Actor.Attributes.Name),
			Image: redact.Text(ev.Actor.Attributes.Image),
		}
		t := time.Unix(0, ev.TimeNano)
		switch ev.Action {
		case "create":
			c.Created = t
		case "start":
			c.Started = t
		}
		d.monitor.AddContainer(c)
	}
}

// list records the containers that exist already, such as service containers.
func (d *docker) list(ctx context.Context) error {
	res, err := d.get(ctx, "/containers/json", url.Values{"all": {"1"}})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var list []struct{ ID string }
	if err := json.NewDecoder(res.Body).Decode(&list); err != nil {
		return err
	}
	for _, item := range list {
		if err := d.inspect(ctx, item.ID); err != nil {
			return err
		}
	}
	return nil
}

func (d *docker) inspect(ctx context.Context, id string) error {
	res, err := d.get(ctx, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		// It may have been removed since it was listed.
		return nil
	}
	defer res.Body.Close()
	var c struct {
		Name    string
		Created time.Time
		State   struct{ StartedAt time.Time }
		Config  struct{ Image string }
	}
	if err := json.NewDecoder(res.Body).Decode(&c); err != nil {
		return err
	}
	d.monitor.AddContainer(monitor.Container{
		ID:      id,
		Name:    redact.Text(strings.TrimPrefix(c.Name, "/")),
		Image:   redact.Text(c.Config.Image),
		Created: c.Created,
		Started: c.State.StartedAt,
	})
	return nil
}
