package main

import "time"

type Config struct {
	Dir        string // directory to serve (default ".")
	Addr       string
	Timeout    time.Duration
	TLS        *TLSConfig
	Auth       *AuthCreds
	Compress   bool
	SPA        string // empty = disabled, otherwise fallback file
	LiveReload *LiveReload
	Upload     *UploadConfig
	Zip        bool
	WebUI      bool
	Dotfiles   bool // show and allow access to dotfiles
}

type TLSConfig struct {
	Cert string
	Key  string
}

type UploadConfig struct {
	Dir      string
	MaxBytes int64
}
