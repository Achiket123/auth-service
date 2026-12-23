package postgres

import (
	"context"
	"testing"
)

func TestNew(t *testing.T) {
	_, err := New(context.Background(), Connection_string)
	if err != nil {
		t.Fatalf("New() error. Expected store got %v", err)
	}
}
