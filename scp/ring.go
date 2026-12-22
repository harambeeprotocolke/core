package scp

import "github.com/harambeeprotocolke/core/ring"

// HashRing and Roles are re-exported from the leaf ring package so existing
// process and app code keeps using scp.HashRing / scp.Roles unchanged.
type HashRing = ring.HashRing

// Roles is the role assignment result for a process.
type Roles = ring.Roles

// NewHashRing creates a hash ring with the given number of virtual nodes per
// physical node; motherTarget <= 0 selects the spec default.
func NewHashRing(motherTarget int) *HashRing { return ring.NewHashRing(motherTarget) }
