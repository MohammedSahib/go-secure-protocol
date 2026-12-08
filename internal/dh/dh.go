package dh

import "math/big"

func PublicValue(p, g, private *big.Int) *big.Int {
	return new(big.Int).Exp(g, private, p)

}
func SharedSecret(peerPublic, private, p *big.Int) *big.Int {
	return new(big.Int).Exp(peerPublic, private, p)

}
