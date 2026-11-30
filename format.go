package slhdsa

import (
	"fmt"
	"io"
)

// Format implements fmt.Formatter. It keeps the secret key material out of
// formatted output: whatever the verb (%v, %+v, %#v, %x, %s, ...), only the
// parameter set name is printed. Use Bytes to obtain the key itself.
//
// The receiver is a value so that both a PrivateKey and a *PrivateKey are
// covered, including when they are elements or exported fields of a printed
// value. A PrivateKey held in an unexported field of another package's
// struct is beyond the reach of this method, as fmt then prints it through
// reflection without calling any method.
func (sk PrivateKey) Format(f fmt.State, verb rune) {
	name := "uninitialized"
	if sk.params != nil {
		name = sk.params.name
	}
	io.WriteString(f, "slhdsa.PrivateKey{"+name+", [redacted]}")
}
