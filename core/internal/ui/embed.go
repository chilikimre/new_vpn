package ui

import "embed"

// Assets contains the embedded web UI files.
//
//go:embed assets/*
var Assets embed.FS
