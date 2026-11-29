package conf

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestNodeConfigValidatesDynamicLimitBeforeStart(t *testing.T) {
	for _, test := range []struct {
		name, input, wantError string
	}{
		{"disabled", `{"LimitConfig":{"EnableDynamicSpeedLimit":false}}`, ""},
		{"missing", `{"LimitConfig":{"EnableDynamicSpeedLimit":true}}`, "requires DynamicSpeedLimitConfig"},
		{"invalid period", `{"LimitConfig":{"EnableDynamicSpeedLimit":true,"DynamicSpeedLimitConfig":{"Periodic":0}}}`, "Periodic must be greater than zero"},
		{"nested options", `{"Options":{"LimitConfig":{"EnableDynamicSpeedLimit":true,"DynamicSpeedLimitConfig":{"Periodic":3,"Traffic":65536,"SpeedLimit":1,"ExpireTime":1}}}}`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cfg NodeConfig
			err := json.Unmarshal([]byte(test.input), &cfg)
			if test.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("unmarshal error = %v, want %q", err, test.wantError)
			}
		})
	}
}
