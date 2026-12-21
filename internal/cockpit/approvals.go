package cockpit

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// CreateEnrolment posts an enrolment intent (POST RouteApprovalEnrolments) with the machine token at the ingest
// base URL, as every machine write. It returns the stored enrolment (201 for a new one, 200 for a retry of the same
// intent). The capability gate refuses it on a Cockpit whose handshake lacks CapabilityApprovals.
func (c *Client) CreateEnrolment(ctx context.Context, in cockpitapi.EnrolmentIntent) (cockpitapi.Enrolment, error) {
	var out cockpitapi.Enrolment
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteApprovalEnrolments, in, &out)
	return out, err
}

// GetEnrolment reads one enrolment (GET RouteApprovalEnrolments/{id}) with the read token at the API base URL,
// with its completion once a person sent it.
func (c *Client) GetEnrolment(ctx context.Context, id string) (cockpitapi.Enrolment, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return cockpitapi.Enrolment{}, errors.New("enrolment id is required")
	}
	ctx, cancel := c.readContext(ctx)
	defer cancel()
	var out cockpitapi.Enrolment
	err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteApprovalEnrolments+"/"+url.PathEscape(id), nil, &out)
	return out, err
}
