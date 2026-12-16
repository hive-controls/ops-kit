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
// version of the client does.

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

// NodePushMaxBodyBytes is the largest request body, in bytes on the wire, of
// one POST RouteFleetNodes (a NodePushRequest): 96 KiB, which is 98304 bytes.
//
// GET RouteFleetNodes is not paged: a server returns every node it keeps in
// one NodeListResponse, so a server bounds the size of the fleet it lists. A
// client never assumes the list is complete beyond what the server states.
const NodePushMaxBodyBytes = 96 << 10
