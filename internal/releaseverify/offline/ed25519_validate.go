package offline

import (
	"crypto/ed25519"
	"errors"
	"math/big"
)

var (
	// Edwards25519 field prime p = 2^255 - 19.
	ed25519P = func() *big.Int {
		p := new(big.Int).Lsh(big.NewInt(1), 255)
		return p.Sub(p, big.NewInt(19))
	}()
	// Curve constant d = -121665 * 121666^-1 mod p.
	ed25519D = func() *big.Int {
		num := new(big.Int).Sub(ed25519P, big.NewInt(121665))
		den := new(big.Int).ModInverse(big.NewInt(121666), ed25519P)
		d := new(big.Int).Mul(num, den)
		return d.Mod(d, ed25519P)
	}()
	// Exponent (p - 5) / 8 for RFC 8032 square root calculation.
	ed25519ExpP58 = func() *big.Int {
		e := new(big.Int).Sub(ed25519P, big.NewInt(5))
		return e.Rsh(e, 3)
	}()
	// sqrt(-1) = 2^((p - 1) / 4) mod p.
	ed25519SqrtM1 = func() *big.Int {
		e := new(big.Int).Sub(ed25519P, big.NewInt(1))
		e.Rsh(e, 2)
		return new(big.Int).Exp(big.NewInt(2), e, ed25519P)
	}()
	// Subgroup order L = 2^252 + 27742317777372353535851937790883648493.
	ed25519L = func() *big.Int {
		l := new(big.Int).Lsh(big.NewInt(1), 252)
		add, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		return l.Add(l, add)
	}()
)

func leBytesToBigInt(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

type ed25519ExtPoint struct {
	X, Y, Z, T *big.Int
}

func ed25519Double(pt ed25519ExtPoint) ed25519ExtPoint {
	p := ed25519P
	mod := func(v *big.Int) *big.Int { return v.Mod(v, p) }

	// RFC 8032 §5.1.4 point doubling on twisted Edwards curve with a = -1.
	A := mod(new(big.Int).Mul(pt.X, pt.X))
	B := mod(new(big.Int).Mul(pt.Y, pt.Y))
	C := mod(new(big.Int).Lsh(mod(new(big.Int).Mul(pt.Z, pt.Z)), 1))
	H := mod(new(big.Int).Add(A, B))
	xPlusY := mod(new(big.Int).Add(pt.X, pt.Y))
	E := mod(new(big.Int).Sub(H, mod(new(big.Int).Mul(xPlusY, xPlusY))))
	G := mod(new(big.Int).Sub(A, B))
	F := mod(new(big.Int).Add(C, G))

	X3 := mod(new(big.Int).Mul(E, F))
	Y3 := mod(new(big.Int).Mul(G, H))
	T3 := mod(new(big.Int).Mul(E, H))
	Z3 := mod(new(big.Int).Mul(F, G))
	return ed25519ExtPoint{X: X3, Y: Y3, Z: Z3, T: T3}
}

func validateEd25519Point(b []byte) error {
	if len(b) != 32 {
		return errors.New("invalid Ed25519 point length")
	}
	var yBytes [32]byte
	copy(yBytes[:], b)
	signBit := (yBytes[31] >> 7) & 1
	yBytes[31] &^= 0x80

	p := ed25519P
	mod := func(v *big.Int) *big.Int { return v.Mod(v, p) }

	y := leBytesToBigInt(yBytes[:])
	if y.Cmp(p) >= 0 {
		return errors.New("non-canonical Ed25519 point encoding")
	}

	y2 := mod(new(big.Int).Mul(y, y))
	u := mod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := mod(new(big.Int).Add(mod(new(big.Int).Mul(ed25519D, y2)), big.NewInt(1)))

	v2 := mod(new(big.Int).Mul(v, v))
	v3 := mod(new(big.Int).Mul(v2, v))
	v7 := mod(new(big.Int).Mul(mod(new(big.Int).Mul(v3, v3)), v))
	uv7 := mod(new(big.Int).Mul(u, v7))
	x := mod(new(big.Int).Mul(mod(new(big.Int).Mul(u, v3)), new(big.Int).Exp(uv7, ed25519ExpP58, p)))

	vx2 := mod(new(big.Int).Mul(v, mod(new(big.Int).Mul(x, x))))
	if vx2.Cmp(u) != 0 {
		negU := mod(new(big.Int).Sub(p, u))
		if vx2.Cmp(negU) != 0 {
			return errors.New("Ed25519 point not on curve")
		}
		x = mod(new(big.Int).Mul(x, ed25519SqrtM1))
		vx2 = mod(new(big.Int).Mul(v, mod(new(big.Int).Mul(x, x))))
		if vx2.Cmp(u) != 0 {
			return errors.New("Ed25519 point not on curve")
		}
	}

	if x.Sign() == 0 && signBit == 1 {
		return errors.New("non-canonical Ed25519 zero x sign bit")
	}
	if uint8(x.Bit(0)) != signBit {
		x = mod(new(big.Int).Sub(p, x))
	}

	// Reject all 8 small-order points (points P with 8*P == identity).
	pt := ed25519ExtPoint{
		X: x,
		Y: y,
		Z: big.NewInt(1),
		T: mod(new(big.Int).Mul(x, y)),
	}
	pt = ed25519Double(ed25519Double(ed25519Double(pt)))
	if pt.X.Sign() == 0 && pt.Y.Cmp(pt.Z) == 0 {
		return errors.New("Ed25519 small-order point")
	}
	return nil
}

func validateEd25519PublicKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key size")
	}
	return validateEd25519Point(pub)
}

func validateEd25519Signature(sig []byte) error {
	if len(sig) != ed25519.SignatureSize {
		return errors.New("invalid Ed25519 signature size")
	}
	if err := validateEd25519Point(sig[:32]); err != nil {
		return err
	}
	s := leBytesToBigInt(sig[32:64])
	if s.Cmp(ed25519L) >= 0 {
		return errors.New("non-canonical Ed25519 signature scalar")
	}
	return nil
}
