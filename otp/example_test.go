package otp_test

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/luminyra/seal/otp"
)

func ExampleTOTP() {
	totp, err := otp.NewTOTP(otp.TOTPConfig{Skew: otp.DefaultSkew})
	if err != nil {
		panic(err)
	}
	secret := []byte("12345678901234567890")
	uri, err := totp.URI(secret, "Luminyra", "alice@example.com")
	if err != nil {
		panic(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	code, err := totp.Code(secret, now)
	if err != nil {
		panic(err)
	}

	// First verification succeeds and returns the step to persist.
	lastStep, err := totp.VerifyAfter(secret, code, now, 0)
	// Replaying the same code is rejected.
	_, replayErr := totp.VerifyAfter(secret, code, now, lastStep)

	fmt.Println(uri)
	fmt.Println(err, errors.Is(replayErr, otp.ErrReplayed), errors.Is(replayErr, otp.ErrInvalidCode))
	// Output:
	// otpauth://totp/Luminyra:alice@example.com?issuer=Luminyra&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
	// <nil> true true
}

func ExampleHOTP() {
	hotp, err := otp.NewHOTP(otp.HOTPConfig{})
	if err != nil {
		panic(err)
	}
	secret := []byte("12345678901234567890")
	code, err := hotp.Code(secret, 0)
	if err != nil {
		panic(err)
	}
	fmt.Println(code, hotp.Verify(secret, code, 0))
	// Output:
	// 755224 <nil>
}

func ExampleVerifyRecoveryCode() {
	codes := []string{"7G4K-9M2P-Q8VX-3WNR", "01AB-CD23-EF45-GH67"}
	stored := make([]otp.RecoveryDigest, len(codes))
	for i, c := range codes {
		d, err := otp.HashRecoveryCode(c)
		if err != nil {
			panic(err)
		}
		stored[i] = d
	}

	// Spaces, lowercase and O/I typos are normalized automatically.
	idx, err := otp.VerifyRecoveryCode("oiab cd23 ef45 gh67", stored)
	// Remove the used digest so it cannot be redeemed again.
	stored = append(stored[:idx], stored[idx+1:]...)
	_, reuseErr := otp.VerifyRecoveryCode(strings.ToLower(codes[1]), stored)

	fmt.Println(idx, err, errors.Is(reuseErr, otp.ErrInvalidRecoveryCode))
	// Output:
	// 1 <nil> true
}
