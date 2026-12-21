package domain

import (
	"strings"
	"time"
	"unicode/utf8"
)

// MaxProjectNameLen is the maximum number of Unicode characters allowed in a project name.
const MaxProjectNameLen = 120

// Project represents an application project owned by a single user along with its selected auth methods.
type Project struct {
	ID          string
	OwnerID     string
	Name        string
	AuthMethods []string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// ValidateProjectName trims and validates a project name.
func ValidateProjectName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", ErrProjectNameRequired
	}
	if utf8.RuneCountInString(name) > MaxProjectNameLen {
		return "", ErrProjectNameTooLong
	}
	return name, nil
}
