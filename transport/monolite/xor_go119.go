//go:build !go1.20

package monolite

import _ "unsafe"

//go:linkname xorWords crypto/cipher.xorWords
//go:noescape
func xorWords(dst, a, b []byte)
