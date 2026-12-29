// Package messages serves models through the Anthropic Messages API format.
// OpenRouter, Fireworks and many self-hosted servers accept this format.
package messages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"

	"graftyvul/pkg/agent/core"
)

const (
	// attemptTimeout limits one request, from the first byte sent to the last
	// byte of the stream.
	attemptTimeout = 10 * time.Minute

	maxRetries = 5
	firstDelay = 2 * time.Second
)

// Endpoint is one server with the Messages API.
type Endpoint struct {
	Provider core.ProviderID
	BaseURL  string

	// APIKey is sent in the x-api-key header, and Token as a bearer token.
	APIKey string
	Token  string
}

// Provider sends requests to one endpoint.
type Provider struct {
	id       core.ProviderID
	complete CompleteFunc
}

// New returns the provider of endpoint. It reads no credentials from the
// environment.
func New(endpoint Endpoint) *Provider {
	options := []option.RequestOption{
		option.WithoutEnvironmentDefaults(),
		option.WithMaxRetries(0),
		option.WithBaseURL(endpoint.BaseURL),
	}
	if endpoint.APIKey != "" {
		options = append(options, option.WithAPIKey(endpoint.APIKey))
	}
	if endpoint.Token != "" {
		options = append(options, option.WithAuthToken(endpoint.Token))
	}
	return &Provider{
		id: endpoint.Provider,
		complete: StreamOp(anthropic.NewClient(options...)).
			WithTimeout(attemptTimeout).
			WithRetry(maxRetries, firstDelay),
	}
}

func (p *Provider) Name() core.ProviderID { return p.id }

func (p *Provider) Complete(ctx context.Context, model core.ModelInfo, request core.Request) (*core.Response, error) {
	response, err := p.complete(ctx, model, request)
	if err != nil {
		return nil, classify(err)
	}
	return response, nil
}

// CompleteFunc sends one request and returns the whole response.
type CompleteFunc func(ctx context.Context, model core.ModelInfo, request core.Request) (*core.Response, error)

// StreamOp returns a CompleteFunc that streams the response from client.
func StreamOp(client anthropic.Client) CompleteFunc {
	return func(ctx context.Context, model core.ModelInfo, request core.Request) (*core.Response, error) {
		stream := client.Messages.NewStreaming(ctx, newParams(model, request))
		defer stream.Close()

		var message anthropic.Message
		var billed billedUsage
		for stream.Next() {
			event := stream.Current()
			if err := message.Accumulate(event); err != nil {
				return nil, fmt.Errorf("read the response stream: %w", err)
			}
			if event.Type == "message_delta" {
				if err := json.Unmarshal([]byte(event.Usage.RawJSON()), &billed); err != nil {
					return nil, fmt.Errorf("read the usage of the response: %w", err)
				}
			}
		}
		if err := stream.Err(); err != nil {
			return nil, err
		}
		if message.StopReason == "" {
			return nil, errStreamCut
		}
		return newResponse(message, billed)
	}
}

// WithTimeout returns f with a limit on the time of each call.
func (f CompleteFunc) WithTimeout(limit time.Duration) CompleteFunc {
	return func(ctx context.Context, model core.ModelInfo, request core.Request) (*core.Response, error) {
		attempt, cancel := context.WithTimeoutCause(ctx, limit, errAttemptTimeout)
		defer cancel()
		response, err := f(attempt, model, request)
		if err != nil && ctx.Err() == nil && context.Cause(attempt) == errAttemptTimeout {
			return nil, errAttemptTimeout
		}
		return response, err
	}
}

// WithRetry returns f with up to n more attempts after an error that can pass.
// The delay starts at first and doubles after each attempt.
func (f CompleteFunc) WithRetry(n int, first time.Duration) CompleteFunc {
	return func(ctx context.Context, model core.ModelInfo, request core.Request) (*core.Response, error) {
		response, err := f(ctx, model, request)
		for delay := first; n > 0 && err != nil && transient(ctx, err); delay *= 2 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
			response, err = f(ctx, model, request)
			n--
		}
		return response, err
	}
}

var (
	errAttemptTimeout = fmt.Errorf("the model did not answer within %s", attemptTimeout)
	errStreamCut      = errors.New("the response stream ended before the message was complete")
)

// transient reports whether the same request can succeed later. An error that
// carries no HTTP status is a broken connection.
func transient(ctx context.Context, err error) bool {
	if ctx.Err() != nil || core.IsContextOverflow(err) {
		return false
	}
	var refused *anthropic.Error
	if !errors.As(err, &refused) {
		return true
	}
	return refused.StatusCode >= http.StatusInternalServerError ||
		slices.Contains([]int{http.StatusOK, http.StatusRequestTimeout, http.StatusConflict, http.StatusTooManyRequests}, refused.StatusCode)
}

// classify wraps err in the core error that callers test for.
func classify(err error) error {
	if core.IsContextOverflow(err) {
		return fmt.Errorf("%w: %w", core.ErrContextOverflow, err)
	}
	var refused *anthropic.Error
	if !errors.As(err, &refused) {
		return err
	}
	switch refused.StatusCode {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
		return fmt.Errorf("%w: %w", core.ErrProviderAuth, err)
	case http.StatusBadRequest, http.StatusNotFound, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return fmt.Errorf("%w: %w", core.ErrInvalidRequest, err)
	}
	return err
}
