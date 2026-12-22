package access

import (
	"errors"
	"fmt"

	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/types"
)

// ErrBadReadPass: the pass is malformed, forged, expired or for another
// process. The caller must fall back to anonymous admission; a bad pass must
// never be worse than no pass.
var ErrBadReadPass = errors.New("access: invalid read pass")

// VerifyReadPass checks a pass at an edge node WITHOUT chain access: the
// embedded issuer key must hash to the declared holder, the signature must
// verify over the body, the process must match, and the slot must be inside
// the pass's validity. Quota consumption is local; the epoch reconciliation
// (3.5.3) settles the difference and never bills unused quota.
func VerifyReadPass(p *types.ReadPass, process string, slot uint64) error {
	if p == nil {
		return fmt.Errorf("%w: nil", ErrBadReadPass)
	}
	if !p.Covers(process, slot) {
		return fmt.Errorf("%w: not valid for %q at slot %d", ErrBadReadPass, process, slot)
	}
	kp, err := keys.FromPublicKey(p.PubKey)
	if err != nil {
		return fmt.Errorf("%w: bad issuer key: %v", ErrBadReadPass, err)
	}
	if kp.Address() != p.Holder {
		return fmt.Errorf("%w: issuer key does not match holder", ErrBadReadPass)
	}
	id := p.ID()
	if !kp.Verify(id[:], p.Signature) {
		return fmt.Errorf("%w: bad issuer signature", ErrBadReadPass)
	}
	return nil
}
