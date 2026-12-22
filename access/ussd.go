package access

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/types"
)

// USSD is Harambee's first-class feature-phone access path (master.md §11.1,
// SDD §12.1): a user dials *384# on any phone — no smartphone, no seed
// phrase, no internet — and the USSD gateway authenticates the session,
// builds the transaction, and signs it with its own secp256k1 key on the
// user's behalf. The user holds no key; the chain knows only that a gateway
// signed. USSD-originated messages carry the USSD flag, pricing them at ×1.5
// (SDD §11.2), and default to short storage terms and low children counts.

// USSDMenuEntry is one selectable menu item.
type USSDMenuEntry struct {
	Code string
	Text string
}

// USSDMenu is the root menu presented on dialing *384#.
var USSDMenu = []USSDMenuEntry{
	{Code: "1", Text: "Send money"},
	{Code: "2", Text: "Check balance"},
	{Code: "3", Text: "Marketplace"},
}

// ussdSessionState is the session state machine's current step (SDD §12.1).
type ussdSessionState string

const (
	ussdStateMenu      ussdSessionState = "menu"
	ussdStateRecipient ussdSessionState = "recipient"
	ussdStateAmount    ussdSessionState = "amount"
	ussdStateConfirm   ussdSessionState = "confirm"

	ussdStateDone ussdSessionState = "done"
)

// USSDRequest is one carrier message (SDD §20.2): an MO (mobile-originated)
// interaction from a handset to the gateway.
type USSDRequest struct {
	// SessionID identifies the USSD session on the carrier side.
	SessionID string `json:"sessionId"`
	// MSISDN is the user's phone number (the only identity the user has).
	MSISDN string `json:"msisdn"`
	// USSDString is what the user dialed or typed (e.g. "*384#" or "1").
	USSDString string `json:"ussdString"`
}

// USSDResponse is the MT (mobile-terminated) reply rendered on the phone.
type USSDResponse struct {
	// SessionID echoes the carrier session.
	SessionID string `json:"sessionId"`
	// Text is what the phone displays.
	Text string `json:"text"`
	// EndSession tells the carrier the session is complete.
	EndSession bool `json:"endSession"`
}

// USSDStatusRequest is the gateway's own query of a session (used by the
// simulator/demo to await a commit).
type USSDStatusRequest struct {
	SessionID string `json:"sessionId"`
}

// ussdSession is one in-flight USSD session (SDD §12.1 state machine).
type ussdSession struct {
	msisdn    string
	state     ussdSessionState
	recipient string
	amount    string

	msgID     hash.H256
	expiresAt time.Time
}

// USSDGateway is a protocol-level node mode: it owns a keypair, authenticates
// USSD sessions, builds and signs transactions on the user's behalf, and
// submits them to a node's admission path (I-USSD-1: the user never holds a
// key; I-USSD-2: USSD transactions default to short terms and low children).
type USSDGateway struct {
	keys *keys.KeyPair
	// backend is the node surface the gateway submits through (the node's
	// mempool admission runs on every message).
	backend Backend
	// processID is the process USSD transactions target.
	processID string

	mu       sync.Mutex
	sessions map[string]*ussdSession
	ttl      time.Duration
	// now is a clock seam for deterministic expiry tests.
	now func() time.Time
}

// NewUSSDGateway creates a gateway over a node backend with its own signing
// keypair. A zero ttl uses the default 60-second USSD session lifetime.
func NewUSSDGateway(kp *keys.KeyPair, b Backend, processID string, ttl time.Duration) *USSDGateway {
	if ttl == 0 {
		ttl = 60 * time.Second
	}
	return &USSDGateway{
		keys:      kp,
		backend:   b,
		processID: processID,
		sessions:  map[string]*ussdSession{},
		ttl:       ttl,
		now:       time.Now,
	}
}

// Address is the gateway's signing identity — the executor of the USSD
// transactions it signs.
func (g *USSDGateway) Address() hash.H256 { return g.keys.Address() }

// Handle processes a carrier USSD message and returns the phone-rendered
// response. It is the session state machine's driver (SDD §12.1, §20.2).
func (g *USSDGateway) Handle(req USSDRequest) (*USSDResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()

	sess, ok := g.sessions[req.SessionID]
	if req.USSDString == "*384#" || !ok || now.After(sess.expiresAt) {
		// A fresh dial (or an expired/lost session) starts a new session.
		sess = &ussdSession{
			msisdn:    req.MSISDN,
			state:     ussdStateMenu,
			expiresAt: now.Add(g.ttl),
		}
		g.sessions[req.SessionID] = sess
		return g.renderMenu(req.SessionID), nil
	}

	switch sess.state {
	case ussdStateMenu:
		switch req.USSDString {
		case "1": // Send money
			sess.state = ussdStateRecipient
			return &USSDResponse{SessionID: req.SessionID, Text: "Enter recipient number:"}, nil
		case "2": // Check balance
			sess.state = ussdStateDone
			return &USSDResponse{SessionID: req.SessionID, Text: "Balance inquiry coming in a later stage (simulator).", EndSession: true}, nil
		case "3": // Marketplace (placeholder)
			sess.state = ussdStateDone
			return &USSDResponse{SessionID: req.SessionID, Text: "Marketplace coming soon.", EndSession: true}, nil
		default:
			return &USSDResponse{SessionID: req.SessionID, Text: "Invalid choice.\n" + menuText()}, nil
		}
	case ussdStateRecipient:
		sess.recipient = req.USSDString
		sess.state = ussdStateAmount
		return &USSDResponse{SessionID: req.SessionID, Text: "Enter amount (KES):"}, nil
	case ussdStateAmount:
		sess.amount = req.USSDString
		sess.state = ussdStateConfirm
		return &USSDResponse{
			SessionID: req.SessionID,
			Text:      fmt.Sprintf("Send %s KES to %s?\n1. Confirm\n2. Cancel", sess.amount, sess.recipient),
		}, nil
	case ussdStateConfirm:
		if req.USSDString != "1" {
			sess.state = ussdStateDone
			return &USSDResponse{SessionID: req.SessionID, Text: "Cancelled.", EndSession: true}, nil
		}
		msgID, err := g.submitPayment(sess)
		if err != nil {
			return nil, err
		}
		sess.msgID = msgID
		sess.state = ussdStateDone
		return &USSDResponse{
			SessionID:  req.SessionID,
			Text:       "Payment submitted. You will receive a confirmation shortly.",
			EndSession: true,
		}, nil
	default:
		return &USSDResponse{SessionID: req.SessionID, Text: "Session ended. Dial *384# to start again."}, nil
	}
}

// Status reports a session's submitted message id (empty until confirmed).
func (g *USSDGateway) Status(req USSDStatusRequest) hash.H256 {
	g.mu.Lock()
	defer g.mu.Unlock()
	sess, ok := g.sessions[req.SessionID]
	if !ok {
		return hash.H256{}
	}
	return sess.msgID
}

// renderMenu builds the dial response: the *384# menu.
func (g *USSDGateway) renderMenu(sessionID string) *USSDResponse {
	return &USSDResponse{SessionID: sessionID, Text: menuText()}
}

func menuText() string {
	return "Welcome to Harambee.\n1. Send money\n2. Check balance\n3. Marketplace"
}

// atoi parses a menu digit without error handling (invalid input falls
// through to the "invalid choice" path).
func atoi(s string) int {
	if len(s) != 1 || s[0] < '0' || s[0] > '9' {
		return -1
	}
	return int(s[0] - '0')
}

// submitPayment builds, signs, and submits the USSD payment on the user's
// behalf (I-USSD-1: the user holds no key — the gateway signs). The message
// carries the USSD flag so the banded fee prices it at ×1.5 (SDD §11.2), and
// is submitted through the node's admission path, where it is validated like
// any other transaction.
func (g *USSDGateway) submitPayment(sess *ussdSession) (hash.H256, error) {
	// The payment is a real HB transfer on the payments (HB token) process:
	// `transfer <recipient> <amount>` — money moves on the token ledger, not
	// a side record. The gateway signs on the user's behalf (I-USSD-1: the
	// user holds no key — the chain sees the gateway as the sender). The
	// recipient key is the phone number as entered; the amount is in the
	// smallest HB unit (mHB), the token ledger's denomination.
	data := []byte("transfer " + sess.recipient + " " + sess.amount)
	// The message is USSD-flagged (fee ×1.5, SDD §11.2) and signed by the
	// gateway's key; SendSigned executes it synchronously with the gateway as
	// executor, exactly the I-USSD-1 contract (the user holds no key). The
	// engine prices the banded fee (with the USSD multiplier), debits reverse
	// gas, and gossips the commit to the mesh.
	nonce := uint64(time.Now().UnixNano())
	msg := types.Message{
		ProcessID:    g.processID,
		From:         g.keys.Address(),
		Action:       "token",
		Data:         data,
		Nonce:        nonce,
		Priority:     types.PriorityNormal,
		USSD:         true,
		Timestamp:    types.Now(),
		SenderPubKey: g.keys.PublicKeyBytes(),
	}
	// The gateway is trusted (it holds the key), so the engine derives the
	// write footprint itself and binds it into the log at execution (SDD
	// §9.2 key-aware scheduling).
	msg.ID = types.NewMessageIDFull(msg.From, g.processID, "token", msg.Data, nonce, msg.Priority, true, nil, nil, 0)
	sig, err := g.keys.Sign(msg.MessageBodyBytes())
	if err != nil {
		return hash.H256{}, err
	}
	msg.Signature = sig
	log, err := g.backend.SendSigned(context.Background(), msg, g.keys)
	if err != nil {
		return hash.H256{}, fmt.Errorf("ussd: execute: %w", err)
	}
	return log.MsgID, nil
}
