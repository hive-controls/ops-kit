package cockpitapi

// Shared size limits (contract 1.3).
//
// Every constant in this file means the same thing: the largest value a client
// may send and that every conforming server must accept. A client keeps its
// requests within these numbers; a server accepts anything up to them, and may
// refuse more (it answers 400 or 413 in the ErrorBody shape, and never
// truncates what it stores). A server may accept larger values, but a client
// must not rely on it.
//
// A limit counts the bytes of the decoded UTF-8 text, not the bytes of its JSON
// encoding: JSON escapes a control character as six bytes ("\u0001") and a
// quote or backslash as two, so a request that holds a maximum-size field can
// be several times larger than the field. The exceptions are MaxRequestBytes and
// NodePushMaxBodyBytes, which bound a whole request body as sent.
//
// The kit does not enforce these limits in this contract version; a later
// version of the client does. The room limits are stated, tested by the
// conformance suite and not yet enforced by the client either.

// MaxRequestBytes is the largest body, in bytes of encoded JSON as sent, of any
// one request a client makes: 1 MiB, the request cap of a server today. The
// limits below bound single fields and can add up to more than this (a full bus
// batch of maximum-size bodies is far larger), so a client splits what it
// sends, a bus batch for example, by encoded size as well as by count, and
// never sends one request over this size. A single entry that is within every
// field limit always fits.
const MaxRequestBytes = 1 << 20

// Bus message limits, for POST RouteBusMessages and the claim, complete,
// release and read posts.
const (
	// BusMaxBatch is the number of messages one POST RouteBusMessages may
	// carry. It equals the kit's outbox batch size. A batch is also bound by
	// MaxRequestBytes, so a client sends fewer messages when they are large.
	BusMaxBatch = 50
	// BusMaxBodyBytes is the size of BusEnvelope.Body.
	BusMaxBodyBytes = 64 << 10
	// BusMaxSubjectBytes is the size of BusEnvelope.Subject.
	BusMaxSubjectBytes = 4 << 10
	// BusMaxKindBytes is the size of BusEnvelope.Kind.
	BusMaxKindBytes = 64
	// BusMaxFromSessionBytes is the size of BusEnvelope.FromSession.
	BusMaxFromSessionBytes = 256
	// BusMaxAgentBytes is the size of an agent name: BusEnvelope.ToAgent and
	// FromAgent, and the Agent of a claim, complete or release.
	BusMaxAgentBytes = 128
	// BusMaxProjectBytes is the size of a project name: BusEnvelope.FromProject
	// and ToProject.
	BusMaxProjectBytes = 128
	// BusMaxNoteBytes is the size of BusCompleteRequest.Note.
	BusMaxNoteBytes = 16 << 10
	// BusMaxReadIDs is the number of ids in BusReadRequest.IDs, one
	// POST RouteBusRead.
	BusMaxReadIDs = 100
)

// Memory push limits, for the fields of one MemoryPushEntry posted to
// RouteMemory. They count decoded text, not encoded JSON bytes (see above).
//
// The push has no title field. The kit sends the entry's title as
// MemoryPushEntry.Summary and the entry's own summary as Narrative, so
// MemoryMaxSummaryBytes is the limit of a title and MemoryMaxNarrativeBytes
// the limit of a summary as the kit's store knows them.
const (
	// MemoryMaxSummaryBytes is the size of MemoryPushEntry.Summary.
	MemoryMaxSummaryBytes = 4 << 10
	// MemoryMaxNarrativeBytes is the size of MemoryPushEntry.Narrative.
	MemoryMaxNarrativeBytes = 16 << 10
	// MemoryMaxBodyBytes is the size of MemoryPushEntry.Body.
	MemoryMaxBodyBytes = 128 << 10
	// MemoryMaxRepoBytes is the size of MemoryPushEntry.Repo.
	MemoryMaxRepoBytes = 256
	// MemoryMaxOtherBytes is the size of each of MemoryPushEntry.Scope, Runtime
	// and ThreadID.
	MemoryMaxOtherBytes = 256
	// MemoryMaxTags is the number of entries of MemoryPushEntry.Tags.
	MemoryMaxTags = 32
	// MemoryMaxTagBytes is the size of one tag.
	MemoryMaxTagBytes = 128
)

// Room limits (contract 1.5). The *Bytes limits count decoded UTF-8 bytes, as
// above: a server answers 413 for more, in the ErrorBody shape, and never
// truncates and never stores any part of the request, nor starts a turn for it.
// A value exactly at a limit is accepted. The counts and seconds are as named.
const (
	// RoomMaxTextBytes is the size of a room message: PostRoomRequest.Text and
	// RoomOwnerRequest.Text.
	RoomMaxTextBytes = 16 << 10
	// RoomMaxDoingBytes is the size of PostRoomRequest.Doing.
	RoomMaxDoingBytes = 256
	// RoomMaxBriefBytes is the size of BriefRoomRequest.Text.
	RoomMaxBriefBytes = 4 << 10
	// RoomMaxPinBytes is the size of PinRoomRequest.Text.
	RoomMaxPinBytes = 512
	// RoomMaxNameBytes is the size of a room name: RoomOwnerRequest.Name and
	// RequestRoomPayload.Name.
	RoomMaxNameBytes = 80
	// RoomMaxPurposeBytes is the size of a room purpose: RoomOwnerRequest.Purpose
	// and RequestRoomPayload.Purpose.
	RoomMaxPurposeBytes = 512
	// RoomMaxNoteBytes is the size of RequestRoomPayload.Note and
	// RoomOwnerRequest.Reason.
	RoomMaxNoteBytes = 512
	// RoomMaxMembers is the number of members of one room, and so of
	// RoomOwnerRequest.Members at create.
	RoomMaxMembers = 50
	// RoomMaxProposedMembers is the number of RequestRoomPayload.Members a seat
	// may propose in a create request.
	RoomMaxProposedMembers = 5
	// RoomMessagesMaxLimit is the largest QueryLimit of the messages route.
	RoomMessagesMaxLimit = 200
	// RoomMessagesDefaultLimit is the number of messages the messages route
	// returns when QueryLimit is absent.
	RoomMessagesDefaultLimit = 50
	// RoomWaitMaxSeconds is the longest a POST RouteRoomsWait is held, whatever
	// WaitRoomRequest.TimeoutSeconds asks. It is below the kit client's request
	// timeout, so a held wait is answered before the client gives up.
	RoomWaitMaxSeconds = 15
	// RoomReadMaxUnread is the number of unread messages a seat's own read
	// returns (the newest; ReadRoomResponse.Skipped counts the rest).
	RoomReadMaxUnread = 30
	// RoomRecentTurns is the number of ended turns, newest first, besides every
	// turn that is not ended, that RoomDetailResponse.Turns carries.
	RoomRecentTurns = 20
	// RoomMaxMentions is the number of seats one message may start turns for;
	// mentions past it start none.
	RoomMaxMentions = 8
	// RoomMaxTurnBudget is the largest turn budget of a room (0 is allowed:
	// seats start no turns), and RoomDefaultTurnBudget the budget of a room
	// created without one. It was 10 before contract 1.7: a server that does not
	// advertise CapabilityRoomsInvites may refuse more than 10 (400), so a client
	// sends more only to one that advertises it.
	RoomMaxTurnBudget     = 30
	RoomDefaultTurnBudget = 6
)

// Discussion limits (contract 1.8, CapabilityRoomsDiscussion; the rules are in
// rooms_discussion.go). They bound what a server lets a discussion do, not only
// what a client may send: a server never runs a discussion past them.
const (
	// RoomMaxDiscussionMinutes is the largest RoomOwnerRequest.Minutes of
	// RoomOwnerDiscuss: a discussion ends at most this many minutes after the
	// action that started or extended it.
	RoomMaxDiscussionMinutes = 120
	// RoomMaxDiscussionTurns is the number of turns one discussion makes free
	// (RoomDiscussion.TurnsUsed): its discussion turns, and the turns a seat's
	// "@handle" or "@owner" starts while it is active. The turn that reaches it
	// ends the discussion. The turns the owner starts by name (the mentions of
	// an owner send, its "@all", a forced turn) are not counted; the discussion
	// turns an owner's message queues are.
	RoomMaxDiscussionTurns = 60
	// RoomDiscussionAwayMinutes is how long a discussion stays on with no word
	// from the owner: no owner message in the room sent from a human session
	// (an admin-token send does not count) and no RoomOwnerDiscuss that starts
	// or extends it.
	RoomDiscussionAwayMinutes = 15
)

// Approval limits (contract 1.9, CapabilityApprovals; the rules are in
// approvals.go). They differ from the limits above in one way: a server does
// not accept more. A value over a *Bytes or count limit, or a field that breaks
// its shape rule, is 400 in the ErrorBody shape, and the server stores nothing
// of the request; a value exactly at a limit is accepted. The *Bytes limits of
// base64url fields count decoded bytes, and those of text fields count bytes,
// which for plain text (PlainASCII) are also its characters.
const (
	// ApprovalMaxCommandBytes is the size of ApprovalUpload.CommandText, which
	// is printable ASCII only (ApprovalCommandTextOK).
	ApprovalMaxCommandBytes = 1024
	// ApprovalMaxPendingPerMachine is the number of requests of one machine a
	// server keeps pending at once: the upload of one more is 409. It counts
	// only requests with the Uploader the new upload would get, so admin
	// uploads for an id never count against that id's machine uploads, and the
	// reverse. No conformance case holds the per-uploader count: the suite's
	// one machine holds a token from the start, so the admin tier never uploads
	// for it. The machine's own limit is lower (one), and that is not part of
	// the contract.
	ApprovalMaxPendingPerMachine = 3
	// ApprovalMaxPerHour is the number of requests of one machine a server
	// accepts in any 3600 seconds by its ReceivedAt: the upload of one more is
	// 429 with Retry-After. It counts per Uploader, as
	// ApprovalMaxPendingPerMachine does, and for the same reason no
	// conformance case holds that.
	ApprovalMaxPerHour = 10
	// ApprovalMaxTTLSeconds is the longest ApprovalUpload.ExpiresAt may be after
	// its CreatedAt, and after the server's clock when the upload arrives (an
	// ExpiresAt later than that is 400). It also bounds how long a request reads
	// pending by the server's clock: no longer than ReceivedAt plus this.
	ApprovalMaxTTLSeconds = 900
	// EnrolmentMaxTTLSeconds is the longest EnrolmentIntent.ExpiresAt may be
	// after its CreatedAt, and after the server's clock when the intent arrives
	// (an ExpiresAt later than that is 400); an enrolment reads open no longer
	// than ReceivedAt plus this.
	EnrolmentMaxTTLSeconds = 600
	// EnrolmentMaxOpenPerMachine is the number of enrolments of one machine a
	// server keeps open at once: the intent of one more is 409. A terminal asks
	// for one passkey at a time.
	EnrolmentMaxOpenPerMachine = 1
	// EnrolmentMaxPerHour is the number of enrolments of one machine a server
	// accepts in any 3600 seconds by their ReceivedAt: one more is 429 with
	// Retry-After, as for an upload. This limit is not held by a conformance
	// case: only a machine token creates an enrolment and the suite has one
	// machine.
	EnrolmentMaxPerHour = 5
	// ApprovalMaxClientDataBytes is the size of client_data_json, in an
	// assertion and in an enrolment completion.
	ApprovalMaxClientDataBytes = 2 << 10
	// ApprovalMaxAuthenticatorDataBytes is the size of authenticator_data.
	ApprovalMaxAuthenticatorDataBytes = 1 << 10
	// ApprovalMaxSignatureBytes is the size of signature.
	ApprovalMaxSignatureBytes = 1 << 10
	// ApprovalMaxCredentialIDBytes is the size of credential_id (the WebAuthn
	// maximum).
	ApprovalMaxCredentialIDBytes = 1023
	// ApprovalMaxCredentialIDs is the number of ApprovalUpload.CredentialIDs
	// (contract 1.10).
	ApprovalMaxCredentialIDs = 16
	// ApprovalMaxUserHandleBytes is the size of user_handle (the WebAuthn
	// maximum).
	ApprovalMaxUserHandleBytes = 64
	// ApprovalMaxPublicKeyBytes is the size of EnrolmentCompletion.PublicKeySPKI.
	ApprovalMaxPublicKeyBytes = 1 << 10
	// ApprovalMaxLabelBytes is the size of EnrolmentIntent.Label, as the
	// machine label everywhere (at most 40 characters).
	ApprovalMaxLabelBytes = 40
	// ApprovalChallengeBytes is the decoded size of ApprovalUpload.Challenge and
	// of the two enrolment challenges: exactly this many bytes.
	ApprovalChallengeBytes = 32
	// ApprovalSessionHintBytes is the size of ApprovalUpload.SessionHint:
	// exactly this many characters.
	ApprovalSessionHintBytes = 8
	// ApprovalMaxRules is the number of ApprovalUpload.Rules.
	ApprovalMaxRules = 8
	// ApprovalMaxRuleIDBytes and ApprovalMaxRuleWordsBytes are the sizes of
	// ApprovalRule.RuleID and Words.
	ApprovalMaxRuleIDBytes    = 64
	ApprovalMaxRuleWordsBytes = 128
	// ApprovalMaxRepoNameBytes is the size of ApprovalUpload.RepoName.
	ApprovalMaxRepoNameBytes = 128
	// ApprovalMaxFolderBytes is the size of ApprovalUpload.Folder.
	ApprovalMaxFolderBytes = 512
	// ApprovalMaxHarnessBytes is the size of ApprovalUpload.Harness.
	ApprovalMaxHarnessBytes = 32
	// ApprovalMaxReasonBytes is the size of ApprovalDenyRequest.Reason.
	ApprovalMaxReasonBytes = 512
	// ApprovalMaxRPIDBytes is the size of EnrolmentIntent.RPID (the longest DNS
	// name).
	ApprovalMaxRPIDBytes = 253
	// ApprovalMaxTransports and ApprovalMaxTransportBytes bound
	// EnrolmentCompletion.Transports: the number of entries and the size of each.
	ApprovalMaxTransports     = 8
	ApprovalMaxTransportBytes = 32
	// ApprovalListMaxLimit is the largest QueryLimit of GET RouteApprovals, and
	// ApprovalListDefaultLimit the number it returns when QueryLimit is absent.
	ApprovalListMaxLimit     = 100
	ApprovalListDefaultLimit = 50
)

// NodePushMaxBodyBytes is the largest request body, in bytes on the wire, of
// one POST RouteFleetNodes (a NodePushRequest): 96 KiB, which is 98304 bytes.
//
// GET RouteFleetNodes is not paged: a server returns every node it keeps in
// one NodeListResponse, so a server bounds the size of the fleet it lists. A
// client never assumes the list is complete beyond what the server states.
const NodePushMaxBodyBytes = 96 << 10
