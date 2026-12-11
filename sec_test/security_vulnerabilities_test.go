package sec_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/dvsekhvalnov/jose2go/base64url"
	"github.com/dvsekhvalnov/jose2go/compact"

	jose "github.com/dvsekhvalnov/jose2go"
	"github.com/dvsekhvalnov/jose2go/arrays"
	"github.com/dvsekhvalnov/jose2go/keys/ecc"
	Rsa "github.com/dvsekhvalnov/jose2go/keys/rsa"
	. "gopkg.in/check.v1"
)

func Test(t *testing.T) { TestingT(t) }

type SecurityTestSuite struct{}

var _ = Suite(&SecurityTestSuite{})

var shaKey = []byte{97, 48, 97, 50, 97, 98, 100, 56, 45, 54, 49, 54, 50, 45, 52, 49, 99, 51, 45, 56, 51, 100, 54, 45, 49, 99, 102, 53, 53, 57, 98, 52, 54, 97, 102, 99}
var aes128Key = []byte{194, 164, 235, 6, 138, 248, 171, 239, 24, 216, 11, 22, 137, 199, 215, 133}

func (s *SecurityTestSuite) Test_InvalidCurve(c *C) {
	// https://www.cs.bris.ac.uk/Research/CryptographySecurity/RWC/2017/nguyen.quan.pdf
	// Attack exploits some ECDH implementations which do not check
	// that ephemeral public key is on the private key's curve.

	//given
	//JWT encrypted with attacker private key, which is equals to (reciever_pk mod 113)
	attackMod113 := "eyJhbGciOiJFQ0RILUVTK0ExMjhLVyIsImVuYyI6IkExMjhDQkMtSFMyNTYiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiZ1RsaTY1ZVRRN3otQmgxNDdmZjhLM203azJVaURpRzJMcFlrV0FhRkpDYyIsInkiOiJjTEFuakthNGJ6akQ3REpWUHdhOUVQclJ6TUc3ck9OZ3NpVUQta2YzMEZzIiwiY3J2IjoiUC0yNTYifX0.qGAdxtEnrV_3zbIxU2ZKrMWcejNltjA_dtefBFnRh9A2z9cNIqYRWg.pEA5kX304PMCOmFSKX_cEg.a9fwUrx2JXi1OnWEMOmZhXd94-bEGCH9xxRwqcGuG2AMo-AwHoljdsH5C_kcTqlXS5p51OB1tvgQcMwB5rpTxg.72CHiYFecyDvuUa43KKT6w"

	//JWT encrypted with attacker private key, which is equals to (reciever_pk mod 2447)
	attackMod2447 := "eyJhbGciOiJFQ0RILUVTK0ExMjhLVyIsImVuYyI6IkExMjhDQkMtSFMyNTYiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiWE9YR1E5XzZRQ3ZCZzN1OHZDSS1VZEJ2SUNBRWNOTkJyZnFkN3RHN29RNCIsInkiOiJoUW9XTm90bk56S2x3aUNuZUprTElxRG5UTnc3SXNkQkM1M1ZVcVZqVkpjIiwiY3J2IjoiUC0yNTYifX0.UGb3hX3ePAvtFB9TCdWsNkFTv9QWxSr3MpYNiSBdW630uRXRBT3sxw.6VpU84oMob16DxOR98YTRw.y1UslvtkoWdl9HpugfP0rSAkTw1xhm_LbK1iRXzGdpYqNwIG5VU33UBpKAtKFBoA1Kk_sYtfnHYAvn-aes4FTg.UZPN8h7FcvA5MIOq-Pkj8A"

	//when
	test, _, err := jose.Decode(attackMod113, Ecc256())

	//then
	c.Assert(err, NotNil)
	fmt.Printf("\nTest_InvalidCurve: err= %v\n", err)
	c.Assert(test, Equals, "")

	//when
	test, _, err = jose.Decode(attackMod2447, Ecc256())

	//then
	c.Assert(err, NotNil)
	fmt.Printf("\nTest_InvalidCurve: err= %v\n", err)
	c.Assert(test, Equals, "")
}

func (s *SecurityTestSuite) Test_AAD_IntegerOverflow(c *C) {
	//Borrowed test case from https://bitbucket.org/b_c/jose4j/commits/b79e67c13c23

	cek := []byte{57, 188, 52, 101, 199, 208, 135, 76, 159, 67, 65, 71, 196, 136, 137, 113, 227, 232, 28, 1, 61, 157, 73, 156, 68, 103, 67, 250, 215, 162, 181, 161}

	aad := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	plainText := make([]byte, 536870928, 536870928)

	//generate random plaintext
	for i := 0; i < len(plainText); i += 8 {
		bytes := arrays.UInt64ToBytes(uint64(i))
		plainText[i] = bytes[0]
		plainText[i+1] = bytes[1]
		plainText[i+2] = bytes[2]
		plainText[i+3] = bytes[3]
		plainText[i+4] = bytes[4]
		plainText[i+5] = bytes[5]
		plainText[i+6] = bytes[6]
		plainText[i+7] = bytes[7]
	}

	enc := &jose.AesCbcHmac{}
	enc.SetKeySizeBits(256)

	iv, cipherText, authTag, _ := enc.Encrypt(aad, plainText, cek)

	// Now shift aad and ciphertext around so that HMAC doesn't change,
	// but the plaintext will change.

	buffer := arrays.Concat(aad, iv, cipherText)

	// Note that due to integer overflow 536870920 * 8 = 64
	newAadSize := 536870920

	newAad := buffer[0:newAadSize]
	newIv := buffer[newAadSize : newAadSize+16]
	newCipherText := buffer[newAadSize+16:]

	//decrypt shifted binary, it should fail, since content is different now
	test, err := enc.Decrypt(newAad, cek, newIv, newCipherText, authTag)

	//if we reach that point HMAC check was bypassed although the decrypted data is different
	fmt.Printf("\nTest_AAD_IntegerOverflow: err= %v\n", err)
	c.Assert(err, NotNil)
	c.Assert(test, IsNil)
}

func (s *SecurityTestSuite) Test_DeflateBomb(c *C) {
	strU := strings.Repeat("U", 400000000)
	strUU := strings.Repeat("U", 100000000)

	payloadMap := map[string]string{
		"U":  strU,
		"UU": strUU,
	}

	payloadBytes, _ := json.Marshal(payloadMap)

	fmt.Println("Uncompressed payload length", len(payloadBytes))
	test, _ := jose.Encrypt(string(payloadBytes), jose.RSA_OAEP, jose.A256GCM, PubKey(), jose.Zip(jose.DEF))
	fmt.Println("Encoded & Compressed token length", len(test))

	start := time.Now()
	payload, headers, err := jose.Decode(test, PrivKey())
	timeElapsed := time.Since(start)
	fmt.Printf("The `decode` took %s\n", timeElapsed)

	c.Assert(payload, Equals, "")
	c.Assert(headers, IsNil)
	c.Assert(err, Equals, jose.ErrSizeExceeded)
}

func (s *SecurityTestSuite) Test_TruncatedAesGcmAuthTag(c *C) {
	token := "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..PEXf1goWOF0SZRe_.Zp3CHYq4ZqM3_opMIy25O50gmQzw_p-nCOiW2ROuQSv80-aD-78n8m103kgPRPCsOt7qrckDRGSDACOBZGr2WovzSC-dxIcW3EsPqtibueyh0p3FY43h-bcbhPzXBdjQPaNTCY0o26wcEV_4FzPYdE9_ngRFIUe_7Kby-E2CWYLFc5D9RO9TLGN5dpHL6l4SOGbNz8M0o4aQuyJv3BV1wj_KswqyVcKBHjm0eh6RmFhoERxWjvt5yeo83bzxTfReVWAxXw.AVLr7JE1r1uiUSLj"
	payload, headers, err := jose.Decode(token, aes128Key)

	c.Assert(payload, Equals, "")
	c.Assert(headers, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_HmacUsingShaWrongKeyTypeBypass(c *C) {
	header := []byte(`{"alg":"HS256"}`)
	payload := []byte(`{"sub":"attacker","admin":true,"iss":"forged"}`)
	forged := base64url.Encode(header) + "." + base64url.Encode(payload) + "."

	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaPub := &rsaPriv.PublicKey

	out, headers, err := jose.Decode(forged, rsaPub)

	c.Assert(out, Equals, "")
	c.Assert(headers, IsNil)
	c.Assert(err, NotNil)

	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPub := &ecPriv.PublicKey

	out, headers, err = jose.Decode(forged, ecPub)

	c.Assert(out, Equals, "")
	c.Assert(headers, IsNil)
	c.Assert(err, NotNil)

	out, headers, err = jose.Decode(forged, rsaPriv)

	c.Assert(out, Equals, "")
	c.Assert(headers, IsNil)
	c.Assert(err, NotNil)

	out, headers, err = jose.Decode(forged, "top secret")

	c.Assert(out, Equals, "")
	c.Assert(headers, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_PanicWithMalformedCEK(c *C) {
	// Verifier's symmetric key (e.g. expects "dir"+A128GCM or A128KW JWEs).
	key := make([]byte, 16)
	headers := []byte(`{"alg":"A128KW","enc":"A128GCM"}`)
	token := base64url.Encode(headers) + "." +
		"." + // empty CEK
		base64url.Encode(make([]byte, 12)) + "." +
		base64url.Encode([]byte("x")) + "." +
		base64url.Encode(make([]byte, 16))

	out, hdr, err := jose.Decode(token, key)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_AesGcmKw_WrongIVSize(c *C) {
	var key = []byte{194, 164, 235, 6, 138, 248, 171, 239, 24, 216, 11, 22, 137, 199, 215, 133}
	token, _ := jose.Encrypt(`{"hello":"world"}`, jose.A128GCMKW, jose.A128GCM, key)

	// tamper original token by injecting malformed IV into header
	parts, _ := compact.Parse(token)

	var header map[string]interface{}
	json.Unmarshal(parts[0], &header)
	header["iv"] = base64url.Encode(make([]byte, 5))

	tamperedHeader, _ := json.Marshal(header)
	parts[0] = tamperedHeader

	tampered := compact.Serialize(parts...)

	out, hdr, err := jose.Decode(tampered, key)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_PanicECDHMalformedEphemeralPublicKey(c *C) {
	// generate (x,y) on P256 curve, so x is single byte when marshalled
	curve := elliptic.P256()
	x := big.NewInt(5)

	rhs := new(big.Int).Exp(x, big.NewInt(3), curve.Params().P)
	rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), x))
	rhs.Add(rhs, curve.Params().B)
	rhs.Mod(rhs, curve.Params().P)

	y := new(big.Int).ModSqrt(rhs, curve.Params().P)

	c.Assert(y, NotNil)
	c.Assert(curve.IsOnCurve(x, y), Equals, true)
	c.Assert(len(x.Bytes()), Equals, 1)

	// forge token
	header := map[string]interface{}{
		"alg": jose.ECDH_ES,
		"enc": jose.A128GCM,
		"epk": map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64url.Encode(x.Bytes()),
			"y":   base64url.Encode(y.Bytes()),
		},
	}

	headerBytes, err := json.Marshal(header)
	c.Assert(err, IsNil)

	token := compact.Serialize(
		headerBytes,
		[]byte{},
		make([]byte, 12),
		[]byte("x"),
		make([]byte, 16),
	)

	out, hdr, err := jose.Decode(token, Ecc256())

	fmt.Printf("\nTest_PanicECDHMalformedEphemeralPublicKey: err= %v\n", err)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_BadCurve(c *C) {
	// given
	token := "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOENCQy1IUzI1NiIsImVwayI6eyJjcnYiOiJQLTM4NCIsImt0eSI6IkVDIiwieCI6Im9uU2VtWjRDOGZoYXhyS1VodDRDTlVlNFlldjFYM2ZDb1dKLVhnTnE4REUiLCJ5IjoiY2NBaWNaNjdYQjNXWWJ0YkZKRkdnWXhkbGN5YzhjRFBkUmlQZ2xMcE8zSSJ9fQ..1aVHzNGF40cH5xayV-weQg.mEsN3XiInMng5YonQrmrpWNtQVOXclNsiMieJRg_F8M.XXoZ4ze4vprNJVLyTwhTxw"

	// when
	out, hdr, err := jose.Decode(token, Ecc256())

	// then
	fmt.Printf("\nTest_BadCurve(): err= %v\n", err)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)

}

func (s *SecurityTestSuite) Test_UnsupportedCurve(c *C) {
	// given
	token := "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOENCQy1IUzI1NiIsImVwayI6eyJjcnYiOiJzZWNwMjU2azEiLCJrdHkiOiJFQyIsIngiOiI0bDU0aWhZV29zMGs2RUN5VkIyS3JwaG5MUzdjSnFjLVl1YkxxYzk2aFQwIiwieSI6ImpKUjBrdFFrdkd2OVBPaFh3bHBfNkNjVklUODE3LWNRSjhVQVhZVVVUNmMifX0..WfXiE1UZArqMzCdnXpvNig.B2tYTfyoLkA674HlSDnE4h4Kw26pTc-tkmxjBJvBDj0.bZuRmTapmqcU3It-Frtu1w"

	// when
	out, hdr, err := jose.Decode(token, Ecc256())

	// then
	fmt.Printf("\nTest_UnsupportedCurve(): err= %v\n", err)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_PanicECDHZeroPaddedEphemeralX(c *C) {
	// valid P-256 point, x left-padded with zero bytes to P-384 (48) / P-521 (66) coordinate size,
	// so ecc.NewPublic() picks a different curve than epk.crv / recipient key
	pub := Ecc256Public()
	c.Assert(elliptic.P256().IsOnCurve(pub.X, pub.Y), Equals, true)

	for _, padTo := range []int{48, 66} {
		x := append(make([]byte, padTo-32), pub.X.FillBytes(make([]byte, 32))...)
		y := pub.Y.FillBytes(make([]byte, 32))

		// forge token
		header := map[string]interface{}{
			"alg": jose.ECDH_ES,
			"enc": jose.A128GCM,
			"epk": map[string]string{
				"kty": "EC",
				"crv": "P-256",
				"x":   base64url.Encode(x),
				"y":   base64url.Encode(y),
			},
		}

		headerBytes, err := json.Marshal(header)
		c.Assert(err, IsNil)

		token := compact.Serialize(
			headerBytes,
			[]byte{},
			make([]byte, 12),
			[]byte("x"),
			make([]byte, 16),
		)

		// when
		out, hdr, err := jose.Decode(token, Ecc256())

		// then
		fmt.Printf("\nTest_PanicECDHZeroPaddedEphemeralX(len(x)=%v): err= %v\n", padTo, err)

		c.Assert(out, Equals, "")
		c.Assert(hdr, IsNil)
		c.Assert(err, NotNil)
	}
}

func (s *SecurityTestSuite) Test_PanicOnEncHelper_NoEncHeader(c *C) {
	// given
	token := "eyJhbGciOiJIUzI1NiIsImN0eSI6InRleHRcL3BsYWluIn0.eyJoZWxsbyI6ICJ3b3JsZCJ9.chIoYWrQMA8XL5nFz6oLDJyvgHk2KA4BrFGrKymjC8E"

	// when
	out, hdr, err := jose.Decode(token, jose.Enc(shaKey, jose.DIR, jose.A128GCM))

	// then
	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

// RSA1_5 key management in jose2go returns rsa.DecryptPKCS1v15's error straight
// to the caller, so Decode distinguishes a PKCS#1 v1.5 conforming encrypted CEK
// from a non-conforming one. RFC 7516 section 11.5 requires the opposite: on
// failure the recipient substitutes a random CEK of the expected length and
// continues, so that the two cases are indistinguishable.
func (s *SecurityTestSuite) Test_Rsa15DecryptionOracle(c *C) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	token, _ := jose.Encrypt(`{"sub":"alice"}`, jose.RSA1_5, jose.A128CBC_HS256, &priv.PublicKey)

	parts := strings.Split(token, ".")
	b64 := base64.RawURLEncoding

	nonConforming := make([]byte, 256)
	rand.Read(nonConforming)
	nonConforming[0] = 0xff // guarantee the integer exceeds the modulus-conforming form

	short := make([]byte, 10)
	rand.Read(short)
	conformingShortCek, _ := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, short)

	right := make([]byte, 32) // A128CBC-HS256 expects a 256-bit CEK
	rand.Read(right)
	conformingRightCek, _ := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, right)

	forged_1 := strings.Join([]string{parts[0], b64.EncodeToString(nonConforming), parts[2], parts[3], parts[4]}, ".")
	forged_2 := strings.Join([]string{parts[0], b64.EncodeToString(conformingShortCek), parts[2], parts[3], parts[4]}, ".")
	forged_3 := strings.Join([]string{parts[0], b64.EncodeToString(conformingRightCek), parts[2], parts[3], parts[4]}, ".")

	out_1, hdr_1, err_1 := jose.Decode(forged_1, priv)
	out_2, hdr_2, err_2 := jose.Decode(forged_2, priv)
	out_3, hdr_3, err_3 := jose.Decode(forged_3, priv)

	c.Assert(out_1, Equals, "")
	c.Assert(hdr_1, IsNil)
	c.Assert(err_1, NotNil)

	c.Assert(out_2, Equals, "")
	c.Assert(hdr_2, IsNil)
	c.Assert(err_2, NotNil)

	c.Assert(out_3, Equals, "")
	c.Assert(hdr_3, IsNil)
	c.Assert(err_3, NotNil)

	// ensure we got same errors for all 3 cases
	c.Assert(err_1.Error(), Equals, err_2.Error())
	c.Assert(err_2.Error(), Equals, err_3.Error())
}

func (s *SecurityTestSuite) Test_AesCbc_WrongIVSize(c *C) {
	// given
	hdr := map[string]interface{}{"alg": jose.RSA_OAEP, "enc": jose.A128CBC_HS256}
	hb, _ := json.Marshal(hdr)
	aad := []byte(compact.Serialize(hb))
	cek := make([]byte, 32)
	iv := make([]byte, 1) // or 16; 1 byte is enough to trigger the panic
	ct := []byte{0x41}    // one byte; not a full CBC block
	al := arrays.UInt64ToBytes(uint64(len(aad) << 3))

	mac := hmac.New(sha256.New, cek[:16])
	mac.Write(arrays.Concat(aad, iv, ct, al))
	tag := mac.Sum(nil)[:16]

	priv := PrivKey()
	encCek, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, cek, nil)

	forged := compact.Serialize(hb, encCek, iv, ct, tag)

	// when
	out, hdr, err := jose.Decode(forged, priv)

	// then
	fmt.Printf("\nTest_AesCbc_WrongIVSize() err= %v\n", err)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_AesCbc_WrongCipherTextSize(c *C) {
	// given
	hdr := map[string]interface{}{"alg": jose.RSA_OAEP, "enc": jose.A128CBC_HS256}
	hb, _ := json.Marshal(hdr)
	aad := []byte(compact.Serialize(hb))
	cek := make([]byte, 32)
	iv := make([]byte, 16) 
	ct := []byte{0x41}    
	al := arrays.UInt64ToBytes(uint64(len(aad) << 3))

	mac := hmac.New(sha256.New, cek[:16])
	mac.Write(arrays.Concat(aad, iv, ct, al))
	tag := mac.Sum(nil)[:16]

	priv := PrivKey()
	encCek, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, cek, nil)

	forged := compact.Serialize(hb, encCek, iv, ct, tag)

	// when
	out, hdr, err := jose.Decode(forged, priv)

	// then
	fmt.Printf("\nTest_AesCbc_WrongCipherTextSize() err= %v\n", err)
	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_AesCbc_EmptyCipherTextSize(c *C) {
	// given
	hdr := map[string]interface{}{"alg": jose.RSA_OAEP, "enc": jose.A128CBC_HS256}
	hb, _ := json.Marshal(hdr)
	aad := []byte(compact.Serialize(hb))
	cek := make([]byte, 32)
	iv := make([]byte, 16) 
	ct := make([]byte, 0) 
	al := arrays.UInt64ToBytes(uint64(len(aad) << 3))

	mac := hmac.New(sha256.New, cek[:16])
	mac.Write(arrays.Concat(aad, iv, ct, al))
	tag := mac.Sum(nil)[:16]

	priv := PrivKey()
	encCek, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, cek, nil)

	forged := compact.Serialize(hb, encCek, iv, ct, tag)
	
	// when
	out, hdr, err := jose.Decode(forged, priv)

	// then
	fmt.Printf("\nTest_AesCbc_EmptyCipherTextSize() err= %v\n", err)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func (s *SecurityTestSuite) Test_AesCbc_WrongAuthTagSize(c *C) {
	// given
	hdr := map[string]interface{}{"alg": jose.RSA_OAEP, "enc": jose.A128CBC_HS256}
	hb, _ := json.Marshal(hdr)
	aad := []byte(compact.Serialize(hb))
	cek := make([]byte, 32)
	iv := make([]byte, 16) 
	ct := make([]byte, 16)    
	al := arrays.UInt64ToBytes(uint64(len(aad) << 3))

	mac := hmac.New(sha256.New, cek[:16])
	mac.Write(arrays.Concat(aad, iv, ct, al))
	tag := mac.Sum(nil)[:10]

	priv := PrivKey()
	encCek, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, cek, nil)

	forged := compact.Serialize(hb, encCek, iv, ct, tag)
	
	// when
	out, hdr, err := jose.Decode(forged, priv)

	// then
	fmt.Printf("\nTest_AesCbc_WrongAuthTagSize() err= %v\n", err)

	c.Assert(out, Equals, "")
	c.Assert(hdr, IsNil)
	c.Assert(err, NotNil)
}

func Ecc256Public() *ecdsa.PublicKey {
	return ecc.NewPublic([]byte{4, 114, 29, 223, 58, 3, 191, 170, 67, 128, 229, 33, 242, 178, 157, 150, 133, 25, 209, 139, 166, 69, 55, 26, 84, 48, 169, 165, 67, 232, 98, 9},
		[]byte{131, 116, 8, 14, 22, 150, 18, 75, 24, 181, 159, 78, 90, 51, 71, 159, 214, 186, 250, 47, 207, 246, 142, 127, 54, 183, 72, 72, 253, 21, 88, 53})
}

func Ecc256() *ecdsa.PrivateKey {
	return ecc.NewPrivate([]byte{193, 227, 73, 203, 97, 236, 112, 36, 140, 232, 1, 3, 76, 56, 52, 225, 184, 142, 190, 17, 97, 203, 37, 175, 56, 116, 31, 120, 95, 207, 196, 196},
		[]byte{123, 201, 103, 8, 239, 128, 149, 43, 83, 248, 210, 85, 95, 231, 43, 132, 30, 208, 69, 136, 98, 139, 29, 55, 138, 89, 73, 57, 80, 14, 201, 201},
		[]byte{84, 73, 131, 102, 144, 215, 92, 175, 41, 240, 221, 2, 157, 219, 49, 179, 221, 184, 171, 169, 210, 213, 21, 197, 1, 36, 101, 232, 23, 212, 169, 220})
}

func PubKey() *rsa.PublicKey {
	key, _ := Rsa.ReadPublic([]byte(pubKey))
	return key
}

func PrivKey() *rsa.PrivateKey {
	key, _ := Rsa.ReadPrivate([]byte(privKey))
	return key
}

var pubKey = `-----BEGIN CERTIFICATE-----
MIICnTCCAYUCBEReYeAwDQYJKoZIhvcNAQEFBQAwEzERMA8GA1UEAxMIand0LTIw
NDgwHhcNMTQwMTI0MTMwOTE2WhcNMzQwMjIzMjAwMDAwWjATMREwDwYDVQQDEwhq
d3QtMjA0ODCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKhWb9KXmv45
+TKOKhFJkrboZbpbKPJ9Yp12xKLXf8060KfStEStIX+7dCuAYylYWoqiGpuLVVUL
5JmHgXmK9TJpzv9Dfe3TAc/+35r8r9IYB2gXUOZkebty05R6PLY0RO/hs2ZhrOoz
HMo+x216Gwz0CWaajcuiY5Yg1V8VvJ1iQ3rcRgZapk49RNX69kQrGS63gzj0gyHn
Rtbqc/Ua2kobCA83nnznCom3AGinnlSN65AFPP5jmri0l79+4ZZNIerErSW96mUF
8jlJFZI1yJIbzbv73tL+y4i0+BvzsWBs6TkHAp4pinaI8zT+hrVQ2jD4fkJEiRN9
lAqLPUd8CNkCAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAnqBw3UHOSSHtU7yMi1+H
E+9119tMh7X/fCpcpOnjYmhW8uy9SiPBZBl1z6vQYkMPcURnDMGHdA31kPKICZ6G
LWGkBLY3BfIQi064e8vWHW7zX6+2Wi1zFWdJlmgQzBhbr8pYh9xjZe6FjPwbSEuS
0uE8dWSWHJLdWsA4xNX9k3pr601R2vPVFCDKs3K1a8P/Xi59kYmKMjaX6vYT879y
gWt43yhtGTF48y85+eqLdFRFANTbBFSzdRlPQUYa5d9PZGxeBTcg7UBkK/G+d6D5
sd78T2ymwlLYrNi+cSDYD6S4hwZaLeEK6h7p/OoG02RBNuT4VqFRu5DJ6Po+C6Jh
qQ==
-----END CERTIFICATE-----`

var privKey = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAqFZv0pea/jn5Mo4qEUmStuhlulso8n1inXbEotd/zTrQp9K0
RK0hf7t0K4BjKVhaiqIam4tVVQvkmYeBeYr1MmnO/0N97dMBz/7fmvyv0hgHaBdQ
5mR5u3LTlHo8tjRE7+GzZmGs6jMcyj7HbXobDPQJZpqNy6JjliDVXxW8nWJDetxG
BlqmTj1E1fr2RCsZLreDOPSDIedG1upz9RraShsIDzeefOcKibcAaKeeVI3rkAU8
/mOauLSXv37hlk0h6sStJb3qZQXyOUkVkjXIkhvNu/ve0v7LiLT4G/OxYGzpOQcC
nimKdojzNP6GtVDaMPh+QkSJE32UCos9R3wI2QIDAQABAoIBAQCUmHBvSkqUHaK/
IMU7q2FqOi0KWswDefEiJKQhRu9Wv5NOgW2FrfqDIXrDp7pg1dBezgeExHLX9v6d
FAOTwbj9/m6t3+r6k6fm7gp+ao3dfD6VgPd12L2oXQ0t5NVQ1UUBJ4/QUWps9h90
3AP4vK/COG1P+CAw4DDeZi9TlwF/Pr7e492GXcLBAUJODA6538ED2nYw8xQcbzbA
wr+w07UjRNimObtOfA0HCIpsx/6LkIqe6iGChisQNgt4yDd/fZ4GWOUIU1hqgK1P
6avVl7Q5Mk0PTi9t8ui1X4EEq6Uils45J5WkobuAnFkea/uKfs8Tn9bNrEoVWgdb
fBHq/8bNAoGBANKmjpE9e+L0RtxP+u4FN5YDoKE+i96VR7ru8H6yBKMcnD2uf5mV
RueEoL0FKHxlGBBo0dJWr1AIwpcPbTs3Dgx1/EQMZLg57QBZ7QcYETPiMwMvEM3k
Zf3G4YFYwUwIQXMYPt1ckr+RncRcq0GiKPDsvzzyNS+BBSmR5onAXd7bAoGBAMyT
6ggyqmiR/UwBn87em+GjbfX6YqxHHaQBdWwnnRX0JlGTNCxt6zLTgCIYxF4AA7eR
gfGTStwUJfAScjJirOe6Cpm1XDgxEQrT6oxAl17MR/ms/Z88WrT73G+4phVvDpVr
JcK+CCESnRI8xGLOLMkCc+5NpLajqWCOf1H2J8NbAoGAKTWmTGmf092AA1euOmRQ
5IsfIIxQ5qGDn+FgsRh4acSOGE8L7WrTrTU4EOJyciuA0qz+50xIDbs4/j5pWx1B
JVTrnhBin9vNLrVo9mtR6jmFS0ko226kOUpwEVLgtdQjobWLjtiuaMW+/Iw4gKWN
ptxZ6T1lBD8UWHaPiEFW2+MCgYAmfSWoyS96YQ0QwbV5TDRzrTXA84yg8PhIpOWc
pY9OVBLpghJs0XlQpK4UvCglr0cDwGJ8OsP4x+mjUzUc+aeiKURZSt/Ayqp0KQ6V
uIlCEpjwBnXpAYfnSQNeGZVVrwFFZ1VBYFNTNZdLmRcxp6yRXN7G1ODKY9w4CFc3
6mHsxQKBgQCxEA+KAmmXxL++x/XOElOscz3vFHC4HbpHpOb4nywpE9vunnHE2WY4
EEW9aZbF22jx0ESU2XJ1JlqffvfIEvHNb5tmBWn4HZEpPUHdaFNhb9WjkMuFaLzh
cydwnEftq+3G0X3KSxp4p7R7afcnpNNqfneYODgoXxTQ4Q7ZyKo72A==
-----END RSA PRIVATE KEY-----`
