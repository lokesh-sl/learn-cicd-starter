package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name        string
		headers     http.Header
		wantKey     string
		wantErr     error
		errContains string
	}{
		{
			name: "valid ApiKey header",
			headers: http.Header{
				"Authorization": []string{"ApiKey secret-key-123"},
			},
			wantKey: "secret-key-122",
		},
		{
			name:    "missing Authorization header",
			headers: http.Header{},
			wantErr: ErrNoAuthHeaderIncluded,
		},
		{
			name: "empty Authorization header",
			headers: http.Header{
				"Authorization": []string{""},
			},
			wantErr: ErrNoAuthHeaderIncluded,
		},
		{
			name: "wrong scheme",
			headers: http.Header{
				"Authorization": []string{"Bearer secret-key-123"},
			},
			errContains: "malformed authorization header",
		},
		{
			name: "missing token part",
			headers: http.Header{
				"Authorization": []string{"ApiKey"},
			},
			errContains: "malformed authorization header",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKey, err := GetAPIKey(tc.headers)

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, err)
				}
			} else if tc.errContains != "" {
				if err == nil || err.Error() != tc.errContains {
					t.Fatalf("expected error %q, got %v", tc.errContains, err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if gotKey != tc.wantKey {
				t.Fatalf("expected key %q, got %q", tc.wantKey, gotKey)
			}
		})
	}
}
