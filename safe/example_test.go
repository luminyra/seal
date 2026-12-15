package safe_test

import (
	"fmt"

	"github.com/luminyra/seal/safe"
)

func Example() {
	// From configuration: the newest key first, older ones after it.
	keys, err := safe.ParseKeyring("2:" + safe.GenerateKey() + "\n1:" + safe.GenerateKey())
	if err != nil {
		panic(err)
	}
	sealed := keys.SealString("sk-live-42", "provider-9")
	plain, err := keys.OpenString(sealed, "provider-9")
	fmt.Println(sealed[:8], plain, err, keys.StaleString(sealed))
	_, err = keys.OpenString(sealed, "provider-8")
	fmt.Println(err)
	// Output:
	// seal1:2: sk-live-42 <nil> false
	// safe: cannot open the value
}
