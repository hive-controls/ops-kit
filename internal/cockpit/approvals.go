package cockpit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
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

// GetEnrolment reads one enrolment (GET RouteApprovalEnrolments/{id}) with the read credential (readTierToken) at the API base URL,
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

// UploadApproval posts a request (POST RouteApprovals) with the machine token at the ingest base URL. body is the
// upload exactly as the machine built it once (it is sent unchanged on every retry, so a retry stays equal). It
// returns the stored request (201 for a new one, 200 for a retry).
func (c *Client) UploadApproval(ctx context.Context, body json.RawMessage) (cockpitapi.Approval, error) {
	var out cockpitapi.Approval
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteApprovals, body, &out)
	return out, err
}

// ListApprovals reads one machine's requests (GET RouteApprovals) with the read credential (readTierToken) at the API base URL: state is
// cockpitapi.ApprovalListPending, ApprovalListDecided or ApprovalListAll, limit 1 to ApprovalListMaxLimit.
func (c *Client) ListApprovals(ctx context.Context, machineID, state string, limit int) (cockpitapi.ApprovalListResponse, error) {
	q := url.Values{}
	q.Set(cockpitapi.QueryMachineID, machineID)
	if state != "" {
		q.Set(cockpitapi.QueryState, state)
	}
	if limit > 0 {
		q.Set(cockpitapi.QueryLimit, strconv.Itoa(limit))
	}
	ctx, cancel := c.readContext(ctx)
	defer cancel()
	var out cockpitapi.ApprovalListResponse
	err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteApprovals+"?"+q.Encode(), nil, &out)
	return out, err
}

// ReportApprovalStatus posts the machine's move of a request (POST RouteApprovals/{id}/status) with the machine
// token at the ingest base URL (204 on success).
func (c *Client) ReportApprovalStatus(ctx context.Context, id string, st cockpitapi.ApprovalStatus) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("request id is required")
	}
	return c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteApprovals+"/"+url.PathEscape(id)+cockpitapi.ApprovalsStatusSuffix, st, nil)
}
