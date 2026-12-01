package crypto

// [MODIFICADO - 2FA/MFA] TOTP de 6 dígitos / 30 s / SHA1, generación de QR (PNG data URL)
// y URI otpauth:// para Google Authenticator, Authy, etc. Validación con skew de 1 periodo.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image/png"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

type TOTPConfig struct {
	Issuer    string
	Account   string
	Secret    string
	Digits    otp.Digits
	Period    uint
	Algorithm otp.Algorithm
}

func GenerateTOTP(issuer, account string) (*TOTPConfig, string, string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: account,
		SecretSize:  20,
		Digits:      otp.DigitsSix,
		Period:      30,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, "", "", err
	}
	qr, err := key.Image(256, 256)
	if err != nil {
		return nil, "", "", err
	}
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, qr); err != nil {
		return nil, "", "", err
	}
	cfg := &TOTPConfig{
		Issuer:    issuer,
		Account:   account,
		Secret:    key.Secret(),
		Digits:    otp.DigitsSix,
		Period:    30,
		Algorithm: otp.AlgorithmSHA1,
	}
	qrDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(buffer.Bytes())
	return cfg, key.Secret(), qrDataURL, nil
}

func (c *TOTPConfig) ProvisioningURI() string {
	key, err := otp.NewKeyFromURL(c.otpauthURL())
	if err != nil {
		return c.otpauthURL()
	}
	return key.URL()
}

func (c *TOTPConfig) otpauthURL() string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		urlEscape(c.Issuer), urlEscape(c.Account), c.Secret, urlEscape(c.Issuer))
}

func GenerateProvisioningURI(issuer, account, secret string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		urlEscape(issuer), urlEscape(account), secret, urlEscape(issuer))
}

func ValidateTOTP(secret, code string, at time.Time) bool {
	if secret == "" || len(code) != 6 {
		return false
	}
	ok, err := totp.ValidateCustom(code, secret, at, totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	return err == nil && ok
}

func urlEscape(value string) string {
	result := ""
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '~' {
			result += string(r)
			continue
		}
		result += fmt.Sprintf("%%%02X", r)
	}
	return result
}
