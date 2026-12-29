package modelalias

import (
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/core"
)

func TestResolve(t *testing.T) {
	tests := []struct {
		name     string
		model    string
		fallback core.ModelID
		want     core.ModelID
		wantErr  error
	}{
		{
			name:     "empty takes the fallback",
			model:    "",
			fallback: core.ModelGLM53,
			want:     core.ModelGLM53,
		},
		{
			name:  "glm 5.3 resolves to the model fireworks serves",
			model: "glm-5.3",
			want:  core.ModelGLM53,
		},
		{
			name:  "glm 5.3 flash resolves to the model fireworks serves",
			model: "glm-5.3-flash",
			want:  core.ModelGLM53Flash,
		},
		{
			name:  "an openrouter id passes through",
			model: "qwen/qwen3-coder-next",
			want:  core.ModelID("qwen/qwen3-coder-next"),
		},
		{
			name:  "an openrouter id with a variant suffix passes through",
			model: "qwen/qwen3-coder:free",
			want:  core.ModelID("qwen/qwen3-coder:free"),
		},
		{
			name:  "the stealth id passes through",
			model: "stealth/union-alpha",
			want:  core.ModelID("stealth/union-alpha"),
		},
		{
			name:    "a claude alias fails",
			model:   "MODEL_SONNET_4_5",
			wantErr: ErrUnknownModel,
		},
		{
			name:    "a claude id fails",
			model:   "global.anthropic.claude-opus-5-5",
			wantErr: ErrUnknownModel,
		},
		{
			name:    "a bare vendor name with no slash still fails",
			model:   "qwen3-coder-next",
			wantErr: ErrUnknownModel,
		},
		{
			name:    "an openai style name with no slash still fails",
			model:   "gpt-9-turbo",
			wantErr: ErrUnknownModel,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Resolve(tt.model, tt.fallback)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}
