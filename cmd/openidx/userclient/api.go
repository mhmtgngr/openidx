package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// APIError is a refusal from the server.
type APIError struct {
	Status           int    `json:"-"`
	Code             string `json:"code"`
	Message          string `json:"error"`
	Description      string `json:"error_description"`
	ApprovalRequired bool   `json:"approval_required"`
}

// plainRefusals says in plain words what a refusal code means for the person.
var plainRefusals = map[string]string{
	"command_rules_need_broker": "This entry has rules on which commands may run, and they can only be applied to " +
		"sessions that pass through OpenIDX. A certificate is not issued for it: open the entry in the web console instead.",
	"recorded_entry_needs_broker": "Sessions on this entry are recorded, and a session opened with a certificate would not be. " +
		"Open the entry in the web console instead.",
	"moderated_entry_needs_broker": "Sessions on this entry need a moderator watching, which a certificate cannot provide. " +
		"Open the entry in the web console instead.",
	"ssh_target_not_granted": "You have no connect access to an SSH entry with this host and login. " +
		"Check both, or ask for access with 'openidx requests create'.",
	"external_ssh_ca_forbidden": "Accounts of external users are not issued SSH certificates. Connect from the web console.",
	"step_up_required":          "This needs a second factor verified just now. Run 'openidx login --fresh --server <url>' and try again.",
}

func (e *APIError) Error() string {
	code := e.Code
	if code == "" {
		code = e.Message // the step-up gate names its refusal in "error"
	}
	if plain, ok := plainRefusals[code]; ok {
		return plain
	}
	if e.ApprovalRequired {
		return "This entry needs an approved request for each connection. Ask for one with 'Request access' on the " +
			"entry in the web console, wait for approval, then try again."
	}
	message := e.Message
	if e.Description != "" {
		message = e.Description
	}
	return fmt.Sprintf("the server answered %d: %s", e.Status, Printable(message))
}

// do calls an API of the signed-in server. A refused access token is refreshed
// once and the call made again: nothing was done with the refused one.
func (c *Client) do(ctx context.Context, method, endpoint string, in, out any) error {
	s, err := c.session(ctx, "")
	if err != nil {
		return err
	}
	var body []byte
	if in != nil {
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		target := s.Server + endpoint
		if endpoint == userInfo {
			target = s.UserInfoEndpoint
		}
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+s.AccessToken)
		req.Header.Set("Accept", "application/json")
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			if s, err = c.session(ctx, s.AccessToken); err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			refusal := &APIError{}
			_ = json.Unmarshal(raw, refusal)
			refusal.Status = resp.StatusCode
			return refusal
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("the server's answer cannot be read: %w", err)
		}
		return nil
	}
}

// userInfo stands for the discovered UserInfo endpoint in do.
const userInfo = ""

// Identity is what UserInfo says about the signed-in person.
type Identity struct {
	Server   string `json:"server"`
	Subject  string `json:"sub"`
	Username string `json:"preferred_username,omitempty"`
	Name     string `json:"name,omitempty"`
	Email    string `json:"email,omitempty"`
}

// WhoAmI asks the server who is signed in.
func (c *Client) WhoAmI(ctx context.Context) (*Identity, error) {
	var id Identity
	if err := c.do(ctx, http.MethodGet, userInfo, nil, &id); err != nil {
		return nil, err
	}
	s, err := c.Store.Load()
	if err != nil {
		return nil, err
	}
	id.Server = s.Server
	return &id, nil
}

// Application is one of the person's applications.
type Application struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	URL         string `json:"base_url,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
}

// Applications lists the person's applications.
func (c *Client) Applications(ctx context.Context) ([]Application, error) {
	var out struct {
		Applications []Application `json:"applications"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/identity/portal/applications", nil, &out)
	return out.Applications, err
}

// AccessRequest is one of the person's access requests.
type AccessRequest struct {
	ID            string     `json:"id"`
	ResourceType  string     `json:"resource_type"`
	ResourceID    string     `json:"resource_id"`
	ResourceName  string     `json:"resource_name"`
	Justification string     `json:"justification,omitempty"`
	Status        string     `json:"status"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// NewAccessRequest is what a request asks for.
type NewAccessRequest struct {
	ResourceType  string `json:"resource_type"`
	ResourceID    string `json:"resource_id,omitempty"`
	ResourceName  string `json:"resource_name,omitempty"`
	Justification string `json:"justification,omitempty"`
	Duration      string `json:"duration,omitempty"`
}

// Requests lists the person's own requests, newest first.
func (c *Client) Requests(ctx context.Context) ([]AccessRequest, error) {
	var out struct {
		Requests []AccessRequest `json:"requests"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/governance/requests?requester_id=me&limit=100", nil, &out)
	return out.Requests, err
}

// CreateRequest files an access request.
func (c *Client) CreateRequest(ctx context.Context, in NewAccessRequest) (*AccessRequest, error) {
	var out AccessRequest
	if err := c.do(ctx, http.MethodPost, "/api/v1/governance/requests", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
