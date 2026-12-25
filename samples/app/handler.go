package sampleapp

import (
	"crypto/md5"
	"crypto/tls"
	"fmt"
)

func insecureClient() *tls.Config {
	_ = md5.New()
	return &tls.Config{InsecureSkipVerify: true}
}

func insecureQuery(userID string) string {
	return fmt.Sprintf("SELECT id FROM accounts WHERE id = '%s'", userID)
}
