package cli

import (
	"context"
	"net/http"
)

// AgyBrokerSocketEnv selects the deployment-owned host broker. The broker
// retains the host's AgY session; the container receives no desktop session,
// credential file, or arbitrary command surface.
const AgyBrokerSocketEnv = "FORGE_AGY_BROKER_SOCKET"

const (
	agyBrokerPath      = brokerPath
	agyBrokerMaxPrompt = brokerMaxPrompt
	agyBrokerMaxReply  = brokerMaxReply
	agyBrokerTurnLimit = brokerTurnLimit
)

type agyBrokerRequest struct {
	Prompt string `json:"prompt"`
}

type agyBrokerResponse = brokerResponse

type agyBrokerComplete = brokerComplete

// ServeAgyBroker provides the one narrow operation a container needs from the
// host's signed-in AgY CLI. It deliberately accepts no model, executable,
// environment, or working-directory input.
func ServeAgyBroker(ctx context.Context, socket, exe string) error {
	return ServeBroker(ctx, socket, "agy", exe)
}

func serveAgyBroker(ctx context.Context, socket string, complete agyBrokerComplete) error {
	return serveBroker(ctx, socket, "agy", complete)
}

func agyBrokerTurn(ctx context.Context, socket, prompt string) (string, error) {
	return brokerTurn(ctx, socket, prompt)
}

func writeAgyBroker(w http.ResponseWriter, status int, response agyBrokerResponse) {
	writeBroker(w, status, response)
}

func agyBrokerFailureClass(err error) string {
	return brokerFailureClass(err)
}

func agyBrokerClassError(class string) error {
	return brokerClassError(class)
}

var _ = agyBrokerRequest{}
