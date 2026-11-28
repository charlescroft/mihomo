//go:build go1.20

package monolite

import "crypto/subtle"

var xorWords = subtle.XORBytes
